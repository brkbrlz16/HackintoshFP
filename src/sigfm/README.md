# SIGFM matcher (vendored)

These files are the SIGFM fingerprint matcher from the goodix-fp-linux-dev
libfprint fork, by Matthieu Charette, Natasha England-Elbro and Timur Mangliev,
licensed **LGPL-2.1-or-later** (see the headers in each file). They are built
into `hfpd` and `fpmatch`, which link OpenCV.

**One change from upstream** (in `sigfm.cpp`, marked "HackintoshFP change"):
the ordering of matched point pairs compared only the frame keypoint's row,
so the de-duplicating `std::set` threw away every match that shared a row with
an earlier one. It now compares the whole pair. Scores are higher as a result,
so templates and thresholds tuned on the original are not comparable.

`sigfm.h` is the C API used by `src/fp_enroll.c`. `sigfm.cpp`, `img-info.hpp`
and `binary.hpp` require OpenCV (`opencv4`) and a C++17 compiler.
