# Third-party notices

OpenSidecar is an independent interoperability project. It is not affiliated
with, endorsed by, or sponsored by Apple Inc. Apple, iPad, iPhone, Mac, macOS,
Sidecar, Continuity, and related names are trademarks of Apple Inc. No Apple
binary, framework, SDK, firmware, or other proprietary file is distributed in
this repository.

## Vendored: libsodium

`external/libsodium/` is a pinned copy of libsodium 1.0.22.

- Project: https://github.com/jedisct1/libsodium
- License: ISC (see `external/libsodium/LICENSE`)

libsodium is used for Curve25519, Ed25519, ChaCha20-Poly1305, HKDF, and
constant-time helpers.

## Optional runtime: OpenSSL 3

The optional Companion Pair-Setup / SRP path loads `libcrypto-3-arm64.dll` or `libcrypto-3-x64.dll` at
runtime. The DLL is **not** committed. Obtain an matching OpenSSL 3 build from a
source you trust (for example the OpenSSL project or a distribution package),
or pass `-OpenSslCryptoDll` to `scripts/build-native-probe.ps1`.

- Project: https://www.openssl.org/
- License: Apache License 2.0

The project does not redistribute the DLL. If you redistribute a build that
bundles it, include the OpenSSL license and notices.

## FFmpeg for Windows ARM64

The ARM64 launcher runs FFmpeg as a separate application. The optional
`scripts/get-arm64-ffmpeg.ps1` downloads the winarm64 GPL build of
[FFmpeg from FFmpeg-Builds](https://github.com/FFmpeg-Builds/FFmpeg-Builds/releases/tag/autobuild-2026-11-30-12-45)
and extracts its accompanying `LICENSE.txt` beside `ffmpeg.exe`.
The repository and the GitHub Actions kit do not bundle FFmpeg.
See [FFmpeg source](https://github.com/FFmpeg/FFmpeg/commit/945159fc5b)
and [build recipes](https://github.com/FFmpeg-Builds/FFmpeg-Builds).

## Reference implementations

Some protocol helpers adapt public, permissively licensed code. The adapted
files carry their own attribution and the upstream hashes are recorded in
`tools/native-sidecar/THIRD_PARTY.md`.

### pyatv (MIT)

- Project: https://github.com/postlund/pyatv
- Pinned revision: `b859a99de6995eef6f4d8580245ca82cff44eedd`
- License: MIT
- Copyright (c) 2020 Pierre Ståhl

The OPACK decoder/encoder and Companion Pair-Verify transcript helpers adapt
the public pyatv implementation. No pyatv source is copied wholesale; the
`THIRD_PARTY.md` file records the reviewed revision and hashes.

### srptools (BSD-3-Clause), optional

The optional RemotePairing probe can use `srptools` when installed separately
under an ignored artifacts directory. It is not vendored.

- Project: https://github.com/idlesign/srptools
- License: BSD-3-Clause

## Windows Driver Samples

The driver projects follow the structure of the Microsoft Windows Driver
Samples. No sample source is vendored here. The original Microsoft samples are
available at https://github.com/microsoft/Windows-driver-samples under the
Microsoft Public License (MS-PL); the license text is kept at
`external/windows-driver-samples/LICENSE`.

## Python packages

The helper tools use the Python standard library where possible. Optional
tools use `cryptography` (Apache-2.0/BSD) and, only if you install them,
`srptools` and `capstone`. Install them from PyPI; they are not vendored.
