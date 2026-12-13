# Public Companion references

`opack_inspect.py` adapts the decoding rules from pyatv's public OPACK decoder,
adding explicit input, nesting, node, bounds and duplicate-key checks. Its
bounded encoder emits supported values without OPACK object-reference
compression; it rejects negative integers because the exact signed wire form
has not been established. Absolute-time payloads remain opaque eight-byte data.

Reference: https://github.com/postlund/pyatv/blob/b859a99de6995eef6f4d8580245ca82cff44eedd/pyatv/support/opack.py

This is an Apple TV Companion interoperability reference, not a verified Sidecar
protocol implementation. The encoder/decoder do not establish Sidecar request
schemas, encrypted Rapport framing or session admission. No Apple binary code is
included.

`companion_auth.py` adapts the Pair-Verify transcript, derivation labels and nonce
rules from the same MIT-licensed pyatv revision, using a supplied signing provider
and adding single-use state enforcement, bounded TLV parsing and error checks.
`compare_companion_auth.py` optionally extracts only the reviewed `hkdf_expand`,
`verify1` and `verify2` functions after verifying the exact source hash.

Reviewed sources at `b859a99de6995eef6f4d8580245ca82cff44eedd`:

- [hap_srp.py](https://github.com/postlund/pyatv/blob/b859a99de6995eef6f4d8580245ca82cff44eedd/pyatv/auth/hap_srp.py):
  SHA-256 `69e2f440a37ae577a7afe19878f810cfff31b63ca4020d426a0ed7661c31b1f0`.
- [hap_tlv8.py](https://github.com/postlund/pyatv/blob/b859a99de6995eef6f4d8580245ca82cff44eedd/pyatv/auth/hap_tlv8.py):
  SHA-256 `8c911f150e4d6b9219415395ded857b3113211fb61e6d685b36d9f3e5008d718`.
- [chacha20.py](https://github.com/postlund/pyatv/blob/b859a99de6995eef6f4d8580245ca82cff44eedd/pyatv/support/chacha20.py):
  SHA-256 `d8edcf73b741388eeb252a37decbcee8f1432953431d55d9a434357556cf7c75`.

Downloaded reference sources stay outside Git under ignored `artifacts/`.

The MIT License (MIT)

Copyright (c) 2020 Pierre Ståhl

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
