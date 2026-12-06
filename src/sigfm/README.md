# SIGFM matcher (vendored)

These files are the SIGFM fingerprint matcher from the goodix-fp-linux-dev
libfprint fork, by Matthieu Charette, Natasha England-Elbro and Timur Mangliev,
licensed **LGPL-2.1-or-later** (see the headers in each file). They are vendored
unmodified and built only into `fpmatch`, which links OpenCV.

`sigfm.h` is the C API used by `src/fp_enroll.c`. `sigfm.cpp`, `img-info.hpp`
and `binary.hpp` require OpenCV (`opencv4`) and a C++17 compiler.
