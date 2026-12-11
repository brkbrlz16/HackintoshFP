#!/bin/bash
# build-deps.sh - build OpenCV 4 for hfpd and fpmatch: static, only the four modules SIGFM uses.
#
#   bash scripts/build-deps.sh            -> deps/opencv/{include,lib}
#   make daemon OPENCV_PREFIX=$PWD/deps/opencv
#
# Why: Homebrew no longer builds bottles for Intel Macs (Tier 3 since September 2026), and its
# opencv@4 depends on dozens of libraries (ffmpeg, codecs, ...) - each new version of any of
# them is compiled from source, which can take hours. hfpd needs only core, imgproc, features2d
# and flann: built here in a few minutes, as static libraries, so nothing needs bundling either.
# CI caches deps/ between runs.
#
# OPENCV_SRC=/path/to/opencv  use that source tree instead of downloading the release.
set -euo pipefail

OPENCV_VERSION="${OPENCV_VERSION:-4.12.0}"
DEPS="${DEPS:-$PWD/deps}"
PREFIX="$DEPS/opencv"
JOBS="$( (sysctl -n hw.ncpu || nproc) 2>/dev/null || echo 4)"

if [ -f "$PREFIX/lib/libopencv_core.a" ] && [ -f "$PREFIX/.version-$OPENCV_VERSION" ]; then
  echo "OpenCV $OPENCV_VERSION already built in $PREFIX"
  exit 0
fi

mkdir -p "$DEPS"
SRC="${OPENCV_SRC:-}"
if [ -z "$SRC" ]; then
  SRC="$DEPS/opencv-$OPENCV_VERSION"
  if [ ! -f "$SRC/CMakeLists.txt" ]; then
    echo "==> Downloading OpenCV $OPENCV_VERSION"
    curl -fsSL --retry 3 -o "$DEPS/opencv.tar.gz" \
      "https://github.com/opencv/opencv/archive/refs/tags/$OPENCV_VERSION.tar.gz"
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
rm -rf "$DEPS/opencv-build"
touch "$PREFIX/.version-$OPENCV_VERSION"

echo "==> Installed:"
find "$PREFIX/lib" -name '*.a' | sort
