# HackintoshFP - tools for the Goodix 27c6:5125 reader
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   make         build build/fpprobe and build/fppair (no OpenCV needed)
#   make test    build and run the tests against a simulated reader
#   make fpmatch build build/fpmatch (enroll/verify) - needs OpenCV
#   make clean

CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Isrc
CXXFLAGS ?= -O2 -g
CXXFLAGS += -std=gnu++17 -Isrc
BUILD  := build

CORE_SRC  := src/fp_proto.c src/fp_wb.c src/fp_dpapi.c src/fp_probe.c
PROBE_SRC := $(CORE_SRC) src/fp_usb.c src/fpprobe.c
PAIR_SRC  := $(CORE_SRC) src/fp_pair.c src/fp_tls.c src/fp_img.c src/fp_capture.c src/fp_usb.c src/fppair.c
TEST_SRC  := $(CORE_SRC) src/fp_pair.c src/fp_tls.c src/fp_img.c src/fp_capture.c \
             src/fp_tmpl.c src/fp_enroll.c tests/mock_dev.c tests/fake_sigfm.c tests/test_main.c
# fpmatch: C glue + the SIGFM C++ (OpenCV). fp_probe is unused here.
MATCH_C   := src/fp_proto.c src/fp_tls.c src/fp_img.c src/fp_capture.c \
             src/fp_tmpl.c src/fp_enroll.c src/fp_usb.c src/fpmatch.c
MATCH_OBJ := $(MATCH_C:src/%.c=$(BUILD)/%.o)
HEADERS   := $(wildcard src/*.h src/sigfm/*.h tests/*.h)

UNAME := $(shell uname -s)
ifeq ($(UNAME),Darwin)
  LIBUSB_PREFIX  ?= $(shell brew --prefix libusb 2>/dev/null)
  OPENSSL_PREFIX ?= $(shell brew --prefix openssl@3 2>/dev/null)
  USB_CFLAGS    := -I$(LIBUSB_PREFIX)/include/libusb-1.0
  CRYPTO_CFLAGS := -I$(OPENSSL_PREFIX)/include
  FRAMEWORKS    := -lobjc -framework IOKit -framework CoreFoundation -framework Security
  PROBE_LIBS := $(LIBUSB_PREFIX)/lib/libusb-1.0.a $(OPENSSL_PREFIX)/lib/libcrypto.a $(FRAMEWORKS)
  PAIR_LIBS  := $(LIBUSB_PREFIX)/lib/libusb-1.0.a $(OPENSSL_PREFIX)/lib/libssl.a \
                $(OPENSSL_PREFIX)/lib/libcrypto.a $(FRAMEWORKS)
  TEST_LIBS  := $(OPENSSL_PREFIX)/lib/libssl.a $(OPENSSL_PREFIX)/lib/libcrypto.a
  # Discover OpenCV rather than assume its layout: find the directory that
  # actually contains opencv2/opencv.hpp, and the dir holding the dylibs.
  OPENCV_PREFIX ?= $(shell brew --prefix opencv 2>/dev/null)
  OPENCV_HDR    := $(shell find -L $(OPENCV_PREFIX)/include -type f -name opencv.hpp -path '*/opencv2/*' 2>/dev/null | head -1)
  OPENCV_INCROOT := $(patsubst %/opencv2/opencv.hpp,%,$(OPENCV_HDR))
  OPENCV_LIBDL  := $(shell find -L $(OPENCV_PREFIX)/lib -name 'libopencv_core*.dylib' 2>/dev/null | head -1)
  OPENCV_LIBDIR := $(dir $(OPENCV_LIBDL))
  OPENCV_CFLAGS := $(if $(OPENCV_INCROOT),-I$(OPENCV_INCROOT),)
  OPENCV_LIBS   := -L$(OPENCV_LIBDIR) -lopencv_core -lopencv_imgproc -lopencv_features2d -lopencv_flann
  MATCH_LIBS := $(LIBUSB_PREFIX)/lib/libusb-1.0.a $(OPENSSL_PREFIX)/lib/libssl.a \
                $(OPENSSL_PREFIX)/lib/libcrypto.a $(FRAMEWORKS) $(OPENCV_LIBS)
  SIGN       := codesign --force --sign -
else
  USB_CFLAGS    := $(shell pkg-config --cflags libusb-1.0 2>/dev/null)
  CRYPTO_CFLAGS :=
  PROBE_LIBS    := $(shell pkg-config --libs libusb-1.0 2>/dev/null) -lcrypto -lm
  PAIR_LIBS     := $(shell pkg-config --libs libusb-1.0 2>/dev/null) -lssl -lcrypto -lm
  TEST_LIBS     := -lssl -lcrypto -lm
  OPENCV_CFLAGS := $(shell pkg-config --cflags opencv4 2>/dev/null)
  OPENCV_LIBS   := $(shell pkg-config --libs opencv4 2>/dev/null)
  MATCH_LIBS    := $(shell pkg-config --libs libusb-1.0 2>/dev/null) -lssl -lcrypto -lm $(OPENCV_LIBS)
  SIGN          := true
endif
# libm for the image enhancement (expf/lroundf)
PROBE_LIBS += -lm
PAIR_LIBS  += -lm
TEST_LIBS  += -lm

.PHONY: all test fpmatch clean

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

# fpmatch (OpenCV). Build explicitly: `make fpmatch`.
fpmatch: $(BUILD)/fpmatch

$(BUILD)/%.o: src/%.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(USB_CFLAGS) $(CRYPTO_CFLAGS) -c $< -o $@

$(BUILD)/sigfm.o: src/sigfm/sigfm.cpp $(HEADERS) | $(BUILD)
	$(CXX) $(CXXFLAGS) $(OPENCV_CFLAGS) -c $< -o $@

$(BUILD)/fpmatch: $(MATCH_OBJ) $(BUILD)/sigfm.o
	$(CXX) -o $@ $(MATCH_OBJ) $(BUILD)/sigfm.o $(MATCH_LIBS)
	$(SIGN) $@

$(BUILD):
	mkdir -p $(BUILD)

clean:
	rm -rf $(BUILD) dist
