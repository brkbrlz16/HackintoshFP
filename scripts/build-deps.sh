#!/bin/bash
# build-deps.sh - build the libraries hfpd and the tools link, as static libraries, into deps/:
#
#   deps/libusb    libusb 1.0     (USB)
#   deps/openssl   OpenSSL 3.5    (the reader's encrypted connection)
#   deps/opencv    OpenCV 4       (the matcher: core, imgproc, features2d, flann only)
#
#   bash scripts/build-deps.sh && make pkg      (the Makefile uses deps/ when it's there)
#
# Why: Homebrew no longer builds bottles for Intel Macs (Tier 3 since September 2026), so
# `brew install` compiles from source - its opencv@4 drags in dozens of libraries (hours), and
# OpenSSL alone takes ~10 minutes. Built here once, with only what's needed; CI keeps deps/ in
# its cache, so later runs skip this entirely. Each library is rebuilt only when its version
# below changes.
#
# OPENCV_SRC=/path/to/opencv  use that source tree instead of downloading the release.
set -euo pipefail

LIBUSB_VERSION=1.0.29
LIBUSB_SHA256=5977fc950f8d1395ccea9bd48c06b3f808fd3c2c961b44b0c2e6e29fc3a70a85
OPENSSL_VERSION=3.5.10
OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
OPENCV_VERSION="${OPENCV_VERSION:-4.12.0}"

DEPS="${DEPS:-$PWD/deps}"
JOBS="$( (sysctl -n hw.ncpu || nproc) 2>/dev/null || echo 4)"
mkdir -p "$DEPS"

# fetch URL FILE [SHA256]
fetch() {
  echo "==> Downloading $(basename "$2")"
  curl -fsSL --retry 3 -o "$2" "$1"
  if [ -n "${3:-}" ]; then
    local got
    got="$( (shasum -a 256 "$2" 2>/dev/null || sha256sum "$2") | awk '{print $1}')"
    if [ "$got" != "$3" ]; then
      echo "checksum mismatch for $(basename "$2"): got $got, expected $3" >&2
      exit 1
    fi
  fi
}

built() { [ -f "$DEPS/$1/.version-$2" ]; }

# ------------------------------------------------------------------ libusb
if built libusb "$LIBUSB_VERSION"; then
  echo "libusb $LIBUSB_VERSION already built"
else
  echo "==> Building libusb $LIBUSB_VERSION (static)"
  W="$DEPS/work-libusb"; rm -rf "$W" "$DEPS/libusb"; mkdir -p "$W"
  fetch "https://github.com/libusb/libusb/releases/download/v$LIBUSB_VERSION/libusb-$LIBUSB_VERSION.tar.bz2" \
        "$W/libusb.tar.bz2" "$LIBUSB_SHA256"
  tar -xjf "$W/libusb.tar.bz2" -C "$W"
  EXTRA=""
  [ "$(uname -s)" = Linux ] && EXTRA="--disable-udev"     # (local test builds only)
  # shellcheck disable=SC2086
  (cd "$W/libusb-$LIBUSB_VERSION" &&
     ./configure --prefix="$DEPS/libusb" --disable-shared --enable-static $EXTRA >/dev/null &&
     make -j "$JOBS" >/dev/null && make install >/dev/null)
  rm -rf "$W"
  touch "$DEPS/libusb/.version-$LIBUSB_VERSION"
fi

# ------------------------------------------------------------------ OpenSSL
if built openssl "$OPENSSL_VERSION"; then
  echo "OpenSSL $OPENSSL_VERSION already built"
else
  echo "==> Building OpenSSL $OPENSSL_VERSION (static libraries only)"
  W="$DEPS/work-openssl"; rm -rf "$W" "$DEPS/openssl"; mkdir -p "$W"
  fetch "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz" \
        "$W/openssl.tar.gz" "$OPENSSL_SHA256"
  tar -xzf "$W/openssl.tar.gz" -C "$W"
  (cd "$W/openssl-$OPENSSL_VERSION" &&
     ./Configure no-shared no-tests no-docs --prefix="$DEPS/openssl" --libdir=lib >/dev/null &&
     make -j "$JOBS" build_libs >/dev/null && make install_dev >/dev/null)
  rm -rf "$W"
  touch "$DEPS/openssl/.version-$OPENSSL_VERSION"
fi

# ------------------------------------------------------------------ OpenCV
PREFIX="$DEPS/opencv"
if [ -f "$PREFIX/lib/libopencv_core.a" ] && built opencv "$OPENCV_VERSION"; then
  echo "OpenCV $OPENCV_VERSION already built"
else
  SRC="${OPENCV_SRC:-}"
  if [ -z "$SRC" ]; then
    SRC="$DEPS/opencv-$OPENCV_VERSION"
    if [ ! -f "$SRC/CMakeLists.txt" ]; then
      fetch "https://github.com/opencv/opencv/archive/refs/tags/$OPENCV_VERSION.tar.gz" "$DEPS/opencv.tar.gz"
      tar -xzf "$DEPS/opencv.tar.gz" -C "$DEPS"
      rm -f "$DEPS/opencv.tar.gz"
    fi
  fi

  echo "==> Building OpenCV $OPENCV_VERSION (core, imgproc, features2d, flann; static) with $JOBS jobs"
  rm -rf "$DEPS/opencv-build" "$PREFIX"
  cmake -S "$SRC" -B "$DEPS/opencv-build" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$PREFIX" \
    -DBUILD_LIST=core,imgproc,features2d,flann \
    -DBUILD_SHARED_LIBS=OFF \
    -DBUILD_TESTS=OFF -DBUILD_PERF_TESTS=OFF -DBUILD_EXAMPLES=OFF -DBUILD_DOCS=OFF \
    -DBUILD_opencv_apps=OFF -DBUILD_JAVA=OFF -DBUILD_opencv_python3=OFF -DBUILD_opencv_python2=OFF \
    -DBUILD_ZLIB=ON \
    -DWITH_IPP=OFF -DWITH_ITT=OFF -DWITH_OPENCL=OFF -DWITH_OPENCLAMDFFT=OFF -DWITH_OPENCLAMDBLAS=OFF \
    -DWITH_LAPACK=OFF -DWITH_EIGEN=OFF -DWITH_TBB=OFF -DWITH_OPENMP=OFF -DWITH_PTHREADS_PF=ON \
    -DWITH_PROTOBUF=OFF -DWITH_FFMPEG=OFF -DWITH_GSTREAMER=OFF -DWITH_1394=OFF -DWITH_AVFOUNDATION=OFF \
    -DWITH_PNG=OFF -DWITH_JPEG=OFF -DWITH_TIFF=OFF -DWITH_WEBP=OFF -DWITH_OPENJPEG=OFF -DWITH_JASPER=OFF \
    -DWITH_OPENEXR=OFF -DWITH_IMGCODEC_HDR=OFF -DWITH_IMGCODEC_SUNRASTER=OFF -DWITH_IMGCODEC_PXM=OFF \
    -DWITH_QT=OFF -DWITH_GTK=OFF -DWITH_VTK=OFF -DWITH_CUDA=OFF -DWITH_KLEIDICV=OFF \
    -DOPENCV_GENERATE_PKGCONFIG=OFF -DCV_TRACE=OFF \
    -DCMAKE_OSX_ARCHITECTURES="$(uname -m)"
  cmake --build "$DEPS/opencv-build" -j "$JOBS"
  cmake --install "$DEPS/opencv-build"
  rm -rf "$DEPS/opencv-build" "$DEPS/opencv-$OPENCV_VERSION"
  touch "$PREFIX/.version-$OPENCV_VERSION"
fi

echo "==> Static libraries in $DEPS:"
find "$DEPS/libusb/lib" "$DEPS/openssl/lib" "$DEPS/opencv/lib" -name '*.a' | sort
