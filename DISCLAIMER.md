# Disclaimer and acceptable use

OpenSidecar is a research and engineering project that implements a native
Windows-to-iPad display transport. It is **not** a supported Apple product and
is not affiliated with Apple Inc.

## Use only on hardware you own

The project includes optional tools that export a Rapport/Continuity identity
from a Mac and import it on Windows so that Windows can authenticate to an iPad
that already trusts that Mac. Those tools are intended only for:

- a Mac you own and control,
- an iPad you own and control,
- a closed test network or a direct USB connection.

Do not use them to access, impersonate, or interfere with devices you do not
own or are not authorized to test.

## Legal responsibility is yours

Interoperability, reverse engineering, and credential export rules differ by
country and by software license. Some uses of this code may violate Apple's
software license terms or local law. You are responsible for determining
whether your use is permitted. If you are unsure, do not use the identity
capture/import features.

This repository contains no Apple code, binaries, keys, pairing records,
UDIDs, serial numbers, credentials, or personal captures. Do not add them.

## No warranty; kernel and driver risk

The repository includes a kernel-mode diagnostic USB driver and a UMDF display
driver. Loading or binding a kernel driver can make a device unusable, trigger
a boot failure, or require a repair install. Use a disposable test machine and
keep a recovery path. The software is provided "as is", without warranty of any
kind. See LICENSE.

## Security-sensitive material

Captured identities contain private keys. Never commit, paste, email, or share
them. The `.gitignore` excludes the default locations, but that is not a
substitute for care. Delete captures after import and protect the Windows
DPAPI-protected files.
