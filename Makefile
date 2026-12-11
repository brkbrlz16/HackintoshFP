# HackintoshFP - tools for the Goodix 27c6:5125 reader
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   make         build build/fpprobe and build/fppair (no OpenCV needed)
#   make test    build and run the tests against a simulated reader
#   make fpmatch build build/fpmatch (enroll/verify) - needs OpenCV 4
#                (Homebrew's opencv@4, or a small static one: bash scripts/build-deps.sh,
#                which also builds libusb and OpenSSL - used instead of Homebrew's when there)
#   make daemon  build build/hfpd, hfpctl, pam_hfp.so, hfp-pamcheck (macOS, OpenCV 4)
#   make pkg     daemon + scripts/build-pkg.sh -> build/HackintoshFP-daemon.pkg
#   make clean

CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Isrc

CXXFLAGS ?= -O2 -g
CXXFLAGS += -std=gnu++17 -Isrc

BUILD := build

CORE_SRC := src/fp_proto.c src/fp_wb.c src/fp_dpapi.c src/fp_probe.c
PROBE_SRC := $(CORE_SRC) src/fp_usb.c src/fpprobe.c
PAIR_SRC := $(CORE_SRC) src/fp_pair.c src/fp_tls.c src/fp_img.c src/fp_capture.c src/fp_usb.c src/fppair.c
TEST_SRC := $(CORE_SRC) src/fp_pair.c src/fp_tls.c src/fp_img.c src/fp_capture.c src/fp_base.c src/fp_tmpl.c src/fp_enroll.c src/daemon/hfp_store.c src/daemon/hfp_policy.c src/daemon/hfp_engine.c src/daemon/hfp_settings.c tests/mock_dev.c tests/fake_sigfm.c tests/test_main.c

# fpmatch: C glue + SIGFM C++ (OpenCV 4)
MATCH_C := src/fp_proto.c src/fp_tls.c src/fp_img.c src/fp_base.c src/fp_capture.c src/fp_tmpl.c src/fp_enroll.c src/fp_usb.c src/fpmatch.c
MATCH_OBJ := $(MATCH_C:src/%.c=$(BUILD)/%.o)

# hfpd: the daemon (macOS: XPC, IOKit, PAM checkpw) + SIGFM
DAEMON_C := src/fp_proto.c src/fp_wb.c src/fp_dpapi.c src/fp_probe.c src/fp_pair.c src/fp_tls.c src/fp_img.c src/fp_capture.c src/fp_base.c src/fp_tmpl.c src/fp_enroll.c src/fp_usb.c src/daemon/hfp_store.c src/daemon/hfp_policy.c src/daemon/hfp_engine.c src/daemon/hfp_settings.c src/daemon/hfpd_sys.c src/daemon/hfpd_secret.c src/daemon/hfpd_peer.c src/daemon/hfpd_prompt.c src/daemon/hfpd.c
DAEMON_OBJ := $(DAEMON_C:src/%.c=$(BUILD)/%.o) $(BUILD)/daemon/hfp_usbidle.o

HEADERS := $(wildcard src/*.h src/sigfm/*.h src/daemon/*.h tests/*.h)
UNAME := $(shell uname -s)

ifeq ($(UNAME),Darwin)
  # libusb and OpenSSL (static): from scripts/build-deps.sh (deps/) when built, else Homebrew
  LIBUSB_PREFIX ?= $(if $(wildcard deps/libusb/lib/libusb-1.0.a),$(CURDIR)/deps/libusb,$(shell brew --prefix libusb 2>/dev/null))
  OPENSSL_PREFIX ?= $(if $(wildcard deps/openssl/lib/libssl.a),$(CURDIR)/deps/openssl,$(shell brew --prefix openssl@3 2>/dev/null))
  USB_CFLAGS := -I$(LIBUSB_PREFIX)/include/libusb-1.0
  CRYPTO_CFLAGS := -I$(OPENSSL_PREFIX)/include

  # macOS frameworks and Basic Security Module library
  FRAMEWORKS := -lobjc -lbsm -framework IOKit -framework CoreFoundation -framework Security
  PROBE_LIBS := $(LIBUSB_PREFIX)/lib/libusb-1.0.a $(OPENSSL_PREFIX)/lib/libcrypto.a $(FRAMEWORKS)
  PAIR_LIBS := $(LIBUSB_PREFIX)/lib/libusb-1.0.a $(OPENSSL_PREFIX)/lib/libssl.a $(OPENSSL_PREFIX)/lib/libcrypto.a $(FRAMEWORKS)
  TEST_LIBS := $(OPENSSL_PREFIX)/lib/libssl.a $(OPENSSL_PREFIX)/lib/libcrypto.a

  # OpenCV 4: the static build from scripts/build-deps.sh when there is one (CI: deps/opencv,
  # or OPENCV_PREFIX=...), else Homebrew's opencv@4. Not the default "opencv" formula (OpenCV 5).
  OPENCV_PREFIX ?= $(if $(wildcard deps/opencv/lib/libopencv_core.a),$(CURDIR)/deps/opencv,$(shell brew --prefix opencv@4 2>/dev/null))
  OPENCV_HDR := $(shell find -L "$(OPENCV_PREFIX)/include" -type f -path '*/opencv2/opencv.hpp' -print -quit 2>/dev/null)
  OPENCV_INCROOT := $(patsubst %/opencv2/opencv.hpp,%,$(OPENCV_HDR))
  OPENCV_LIBDL := $(shell find -L "$(OPENCV_PREFIX)/lib" \( -name 'libopencv_core*.dylib' -o -name 'libopencv_core.a' \) -print -quit 2>/dev/null)
  OPENCV_LIBDIR := $(patsubst %/,%,$(dir $(OPENCV_LIBDL)))
  OPENCV_CFLAGS := $(if $(OPENCV_INCROOT),-I$(OPENCV_INCROOT),)
  # dependents first (matters for static libraries); a static build adds its own zlib
  OPENCV_LIBS := -L$(OPENCV_LIBDIR) -lopencv_features2d -lopencv_flann -lopencv_imgproc -lopencv_core \
                 $(if $(filter %.a,$(OPENCV_LIBDL)),$(wildcard $(OPENCV_LIBDIR)/opencv4/3rdparty/*.a),)

  MATCH_LIBS := $(LIBUSB_PREFIX)/lib/libusb-1.0.a $(OPENSSL_PREFIX)/lib/libssl.a $(OPENSSL_PREFIX)/lib/libcrypto.a $(FRAMEWORKS) $(OPENCV_LIBS)
  SIGN := codesign --force --sign -
else
  USB_CFLAGS := $(shell pkg-config --cflags libusb-1.0 2>/dev/null)
  CRYPTO_CFLAGS :=
  PROBE_LIBS := $(shell pkg-config --libs libusb-1.0 2>/dev/null) -lcrypto -lm
  PAIR_LIBS := $(shell pkg-config --libs libusb-1.0 2>/dev/null) -lssl -lcrypto -lm
  TEST_LIBS := -lssl -lcrypto -lm
  OPENCV_CFLAGS := $(shell pkg-config --cflags opencv4 2>/dev/null)
  OPENCV_LIBS := $(shell pkg-config --libs opencv4 2>/dev/null)
  MATCH_LIBS := $(shell pkg-config --libs libusb-1.0 2>/dev/null) -lssl -lcrypto -lm $(OPENCV_LIBS)
  SIGN := true
endif

# libm for image enhancement (expf/lroundf)
PROBE_LIBS += -lm
PAIR_LIBS += -lm
TEST_LIBS += -lm

.PHONY: all test fpmatch daemon pkg clean

# Default build
all: $(BUILD)/fpprobe $(BUILD)/fppair

# fpprobe
$(BUILD)/fpprobe: $(PROBE_SRC) $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(USB_CFLAGS) $(CRYPTO_CFLAGS) -o $@ $(PROBE_SRC) $(PROBE_LIBS)
	$(SIGN) $@

# fppair
$(BUILD)/fppair: $(PAIR_SRC) $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(USB_CFLAGS) $(CRYPTO_CFLAGS) -o $@ $(PAIR_SRC) $(PAIR_LIBS)
	$(SIGN) $@

# Unit tests
$(BUILD)/fptests: $(TEST_SRC) $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(CRYPTO_CFLAGS) -Itests -Isrc/daemon -o $@ $(TEST_SRC) $(TEST_LIBS)

test: $(BUILD)/fptests
	./$(BUILD)/fptests

# Compile C source files
$(BUILD)/%.o: src/%.c $(HEADERS) | $(BUILD)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Isrc/daemon $(USB_CFLAGS) $(CRYPTO_CFLAGS) -c $< -o $@

# hfpd's one Objective-C file: macOS's idle suspend for the reader (IOUSBHost.framework)
$(BUILD)/daemon/hfp_usbidle.o: src/daemon/hfp_usbidle.m src/daemon/hfp_usbidle.h | $(BUILD)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -fobjc-arc -Isrc/daemon -c $< -o $@

# Compile SIGFM C++ source
$(BUILD)/sigfm.o: src/sigfm/sigfm.cpp $(HEADERS) | $(BUILD)
	$(CXX) $(CXXFLAGS) $(OPENCV_CFLAGS) -c $< -o $@

# Public fpmatch target; the executable is build/fpmatch
fpmatch: $(BUILD)/fpmatch

# Link fpmatch
$(BUILD)/fpmatch: $(MATCH_OBJ) $(BUILD)/sigfm.o
	$(CXX) -o $@ $(MATCH_OBJ) $(BUILD)/sigfm.o $(MATCH_LIBS)
	$(SIGN) $@

# Daemon, client, PAM module, PAM load checker (macOS)
daemon: $(BUILD)/hfpd $(BUILD)/hfpctl $(BUILD)/pam_hfp.so $(BUILD)/hfp-pamcheck $(BUILD)/hfp-agent $(BUILD)/HackintoshFP.so $(BUILD)/hfp-authcheck $(BUILD)/hfp-lwtest

$(BUILD)/hfpd: $(DAEMON_OBJ) $(BUILD)/sigfm.o
	$(CXX) -o $@ $(DAEMON_OBJ) $(BUILD)/sigfm.o $(MATCH_LIBS) -lpam -framework IOUSBHost -framework Foundation
	$(SIGN) $@

$(BUILD)/hfpctl: src/ctl/hfpctl.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -Isrc/daemon -o $@ src/ctl/hfpctl.c
	$(SIGN) $@

# OpenPAM loads modules with dlopen: a Mach-O bundle exporting pam_sm_*
$(BUILD)/pam_hfp.so: src/pam/pam_hfp.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -Isrc/daemon -fvisibility=hidden -bundle -o $@ src/pam/pam_hfp.c -lpam
	$(SIGN) $@

$(BUILD)/hfp-pamcheck: src/tools/hfp-pamcheck.c | $(BUILD)
	$(CC) $(CFLAGS) -o $@ src/tools/hfp-pamcheck.c -lpam
	$(SIGN) $@

# Lock-screen agent: system frameworks only (signed with the hardened runtime in the package)
$(BUILD)/hfp-agent: src/agent/hfp-agent.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -Isrc/daemon -o $@ src/agent/hfp-agent.c -framework ApplicationServices -framework Carbon -framework CoreFoundation -framework IOKit -framework AudioToolbox

# Authorization plugin (loaded into authorizationhost): system frameworks only
$(BUILD)/HackintoshFP.so: src/authplugin/hfp-authplugin.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -Isrc/daemon -fvisibility=hidden -bundle -o $@ src/authplugin/hfp-authplugin.c -framework Security -framework CoreFoundation

$(BUILD)/hfp-authcheck: src/tools/hfp-authcheck.c | $(BUILD)
	$(CC) $(CFLAGS) -o $@ src/tools/hfp-authcheck.c -framework Security
	$(SIGN) $@

# CI only (not packaged): the lock-screen message read/write, as hfpd does it
$(BUILD)/hfp-lwtest: src/tools/hfp-lwtest.c src/daemon/hfpd_sys.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -Isrc/daemon -o $@ src/tools/hfp-lwtest.c src/daemon/hfpd_sys.c $(FRAMEWORKS) -lpam
	$(SIGN) $@

pkg: daemon
	bash scripts/build-pkg.sh

# Build directory
$(BUILD):
	mkdir -p $(BUILD)

# Clean everything
clean:
	rm -rf $(BUILD) dist
# (deps/ - the OpenCV from scripts/build-deps.sh - is kept: rm -rf deps to rebuild it)
