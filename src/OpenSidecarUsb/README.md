# Configuration 5 transport component

This folder contains a kernel static library, a **KMDF diagnostic driver** and a
Windows control tool. The diagnostic package is built and test-signed, and it is
the path the reference hardware runs use: it performs the vendor `SET_MODE`
transition, selects configuration 5, starts NCM2/NCM4 and carries the NCM4 bulk
traffic that the userspace IP stack consumes. A bounded asynchronous bulk path
and diagnostic raw usbmux stream are provided; this folder itself has no full
usbmux daemon/pairing, IP stack, native enrollment or Sidecar session, and it
sends no video. Those layers live in `src/OpenSidecarEncoder`.

> **Public snapshot note.** Parts of this log link to private research notes that
> are not part of this repository. The current verified state is in
> `docs/status.md` and the evidence gates are in `docs/research.md`.

Build with an installed WDK and check current readiness:

```powershell
./scripts/build-usb-diagnostic.ps1
./scripts/run-usb-diagnostic.ps1 -CheckOnly
```

Output: `build/usb-diagnostic-package/` with SYS, INF, CAT, public CER, control EXE
and a SHA-256 manifest. The staged build compiles the driver, library and control
tool, and its source-bound package validation checks signatures and hashes.
`ConfigPlanTest` passes 383 checks against saved USB captures and malformed
variants, including rejection of unsupported or duplicate configuration-5
alternate settings. The staged build disables PREfast and does not run the
installed-WDK InfVerif/ApiValidator gates. Kernel runtime, removal, power
transitions, mode switching, binding and rollback are **not** validated by
these checks.

If the system-wide WDK toolset is absent, the repo's staged WDK payload can
rebuild the driver and user-mode tools without registering a system toolset:

```powershell
./scripts/build-usb-staged-wdk.ps1
./scripts/package-usb-staged-wdk.ps1
./scripts/test-usb-preparation.ps1
```

The staged compiler build disables PREfast and uses saved descriptor fixtures.
Package preparation creates a short-lived self-signed test certificate in
memory, writes its PFX only under `.task-tmp` for SignTool, signs the driver and
catalog, validates the source-bound manifest, and deletes the PFX and key. Only
the public CER is retained in the package. It does not trust the certificate or
install/load the driver.

## Current deployment gate

An earlier Windows host reported Secure Boot enabled and active Code Integrity
options `57345` (`0xe001`), with TESTSIGN off. On the continuation host, the
2026-10-30 read-only check reported Secure Boot off and active Code Integrity
options `8193` (`0x2001`); test-signed code was still disallowed. The shell was
not elevated, so current BCD and BitLocker/recovery status were not confirmed.
The diagnostic package uses a self-signed test certificate, not Microsoft
production signing, and must not be installed unless the current boot policy,
exact package/signer, elevation, and rollback path are reviewed. The prepared
scripts do not change Secure Boot, BCD, encryption settings, reboot Windows, or
disable signature enforcement. [Microsoft's test-signing requirements](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option)
apply; Secure Boot being off alone does not permit test-signed code.

## Diagnostic commands

The device is exclusive-open, its INF ACL permits SYSTEM/administrators, and every
IOCTL requires read/write access. Replies use ABI v2, fixed at 116 bytes;
only status, public descriptors, endpoint addresses and class-request bytes are
exposed. No serials, pairing records, account tokens or kernel pointers appear.
Bulk IOCTLs have a separate bounded request/reply envelope. See
[bulk readiness](../../research/usb-bulk-readiness-20261009.md) for lifetime,
cancellation and live verification requirements.
`QueryPipes` returns cached actual packet sizes in a separate 16-byte v1 reply;
it sends no USB request and is allowed during pending bulk IO. The direct mux
client uses the measured OUT size for ZLP, rather than assuming 512 bytes.

| Command | Operation |
|---|---|
| `status` | Read raw four-byte Apple GET_MODE; snapshot descriptor count/state |
| `mode3` | One SET_MODE 3 request, then invalidate pipes and await enumeration |
| `select5` | Read fresh descriptors, select value 5 with NCM data alt 0, verify configuration and actual alternates |
| `ncm2` | GET_NTB_PARAMETERS on NCM control interface 2 |
| `ncm4` | GET_NTB_PARAMETERS on NCM control interface 4 |
| `start2` | Negotiate function 2 at alt 0, read back settings, select data interface 3 alt 1 |
| `start4` | Negotiate function 4 at alt 0, read back settings, select data interface 5 alt 1 |
| `send-frame2 <ethernet-frame.bin>` | Validate config 5 and active NCM2 NTB16 settings, encode one Ethernet frame, and issue one bounded bulk OUT transfer |
| `send-frame4 <ethernet-frame.bin>` | Same one-frame operation through the NCM4 bulk OUT pipe when its negotiated format is NTB16 |
| `read-ncm2` | Read and decode NCM2 bulk IN traffic within an eight-read bound |
| `read-ncm4` | Same bounded receive check through NCM4 |
| `release` | Deconfigure the device and drop all published pipe handles |

The `send-frame` commands are low-level transport probes. They require the
diagnostic driver to be active with configuration 5 selected and the chosen
NCM data alternate already started. They send exactly the supplied Ethernet
frame inside one validated NTB16 block and report only the completion count;
they do not discover addresses, authenticate Companion, request Sidecar
admission, or imply that the iPad consumed or displayed the packet. Do not use
them with guessed endpoints or synthetic RTP/session values.
The `read-ncm` commands query the selected function's actual 28-byte input
parameters and endpoint packet size, require complete NCM blocks, and report
only block sequences and frame counts. They keep frame payloads in memory and
do not save or print them. A short block length is accepted only when the USB
bulk completion proves a short packet.

GET_MODE reply bytes are not treated as a direct mode number. No mode change or
configuration selection runs automatically in DriverEntry, hardware preparation
or D0 entry. Queue requests are serialized at PASSIVE_LEVEL. D0 exit/removal
invalidates pipe state and hardware release closes the USBD registration.
USB requests allocate timers and use a three-second synchronous timeout.

The shared submission helper calls
[USBD_AssignUrbToIoStackLocation](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/usbdlib/nf-usbdlib-usbd_assignurbtoiostacklocation)
before formatting/sending the WDF request. This preserves the bus FileObject and
opaque context required for URBs allocated through the modern USBD contract.
The prior static-library Arg1-only submission has been replaced.

## Operator test and recovery

Only after the boot/signing gate has been resolved, in an elevated PowerShell:

```powershell
./scripts/usb-diagnostic-bind.ps1 -CheckOnly
./scripts/usb-diagnostic-bind.ps1
./scripts/run-usb-diagnostic.ps1 -SwitchMode
# Add -StartNcm to the runner above when ready to include the optional setup gate.
./scripts/usb-diagnostic-bind.ps1 -Restore
```

Binding insists on one present whole 05ac:12ab device with the original composite
service, rejects unknown lower filters, checks package hashes/signatures and saves
the original INF hash and explicit per-device security descriptor before changes.
It imports only the package's public test certificate into the machine's Root and
TrustedPublisher stores, then forces the matching diagnostic INF. The diagnostic
INF replaces AppleLowerFilter/OriginalConfigurationValue so Apple's device policy
does not continue controlling the configuration. Apple's original INF re-adds
these values on restore. No MI_04/05 WinUSB binding is used.

Restoration requires the same connected device and saved original INF hash; it
restores the pre-test security descriptor and forces the original Apple INF.
It does not automatically remove the staged diagnostic driver package, certificate
or saved snapshot: keep them until Apple usbmux is verified. The certificate may
also be used by the existing virtual-display package. A failed installation can
leave a saved snapshot; inspect actual service/binding before retrying or restoring.
Binding, security restoration and mode recovery remain hardware-test requirements.

The test runner logs under ignored `artifacts/usb-debug`. With `-SwitchMode` it sends
exactly one mode request and waits up to 30 seconds for the diagnostic device to
return. It never retries the vendor write. Without `-StartNcm` it attempts only
configuration selection and class queries. It passes only after configuration 5,
the two usbmux bulk endpoints, both NCM data interfaces inactive, and both 28-byte GET_NTB_PARAMETERS
replies with length field 28. Its `finally` attempts deconfiguration, retaining the
primary failure in the report. Mode re-enumeration itself still needs observation;
a timeout may require operator recovery/replug. These controls establish the USB
control gate only; NTB traffic, IPv6, usbmux and native Sidecar are later gates.

`-StartNcm` additionally runs `start2` and `start4` and requires both data
interfaces at alt 1 with all six expected bulk endpoints. Setup retains the
mandatory NTB16 reset format even when a device also advertises optional NTB32;
the native transport currently implements NTB16. It does not send SET_NTB_FORMAT.
Input is capped at 16 KiB, with up to 16
datagrams when the extended 8-byte input-size form is supported. Optional maximum
datagram/CRC/filter controls follow descriptor capabilities; advertised controls
must succeed rather than silently falling back after a STALL. Readback verifies
input size/count, format, 1514-byte maximum frame when adjustable, and disabled
CRC when adjustable. OUT limits/alignment are retained for the future bulk codec.
After a setup failure, pipe state is invalidated and release/reselection is
required. A duplicate start is rejected without changing a working link.
No IP/link-up or native-session success is inferred from interface activation.

`ConfigPlan.h` validates the measured mode-3 configuration 5 and selects all six
interfaces: PTP 0, usbmux 1, NCM controls 2/4. It validates NCM data 3/5 at both
alternate settings, and initial selection uses alt 0 (zero data endpoints).
It retains each CDC Union subordinate interface number and uses that parsed
association through configuration selection and the WinUSB control/data setup.
The parser still accepts only the measured pairs 2/3 and 4/5, configuration 5,
and the six known bulk endpoints; it accepts control 4 with no notification
endpoint. Length errors, duplicate selected interfaces/endpoints, wrong classes,
wrong Union mappings and missing data alternate settings are rejected.
NCM version, capabilities and Ethernet maximum segment size are also checked.

`SelectConfig5` uses `USBD_SelectConfigUrbAllocateAndBuild`, submits a real
`URB_FUNCTION_SELECT_CONFIGURATION`, validates all returned pipe handles and
reads back the actual configuration using `URB_FUNCTION_GET_CONFIGURATION`.
Only then does it publish the handles. Requests have a three-second timeout.
This avoids libusb/UsbDk's no-op configuration API and
[WDF's documented first-configuration restriction](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfusb/nf-wdfusb-wdfusbtargetdeviceselectconfig).
The [USB bus selection procedure](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/how-to-select-a-configuration-for-a-usb-device)
is the reference for the raw URB path.

`SelectNcmData` uses
[USBD_SelectInterfaceUrbAllocateAndBuild](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/usbdlib/nf-usbdlib-usbd_selectinterfaceurballocateandbuild)
to activate one negotiated data interface at a time, validates returned bulk
pipes, and verifies the actual alternate using GET_INTERFACE. NCM setup derives
from the [USB-IF NCM specification](https://www.usb.org/document-library/network-control-model-devices-specification-v10-and-errata-and-adopters-agreement).
The compiled ordering and offline plan checks still need hardware verification.

`BulkRead`/`BulkWrite` use a separate power-managed parallel queue, asynchronous
original-request forwarding and completion cleanup. Only six validated bus pipe
slots are accepted; packet sizes come from the bus. Buffers are capped at 1 MiB
and negotiated NCM limits, with at most one request per pipe. Pending bulk
requests block all control/configuration changes. The persistent Python client
and NTB codec are joined in `tools/native-sidecar/native_usb.py`; a bounded
`ncm_probe.py` is prepared. No actual bulk request has run against the iPad.
`raw_usbmux_probe.py` additionally prepares direct lockdownd QueryType on usbmux
pipes while this driver owns the device; see
[raw mux readiness](../../research/raw-usbmux-readiness-20261009.md). This is a
single diagnostic stream, not full usbmux daemon/pairing/native Sidecar support.

`usb_coexistence_probe.py --prepare` prepares both NCM functions and runs their
passive reads alongside raw usbmux QueryType on one handle, draining workers
before deconfiguration. See [combined readiness](../../research/usb-coexistence-readiness-20261009.md)
for the later hardware command and the current boot-policy gate. Offline tests
cover orchestration only; physical coexistence remains unverified.

Integration requirements:

- Bind only the measured whole 05ac:12ab iPad, above the actual USB PDO, not an
  MI function child under usbccgp. Verify device identity before calling.
- Register a USBD handle and provide the actual lower I/O target. Link WDF,
  Usbdex and kernel dependencies in the final driver. Registration and closing
  the handle belong to that driver's lifecycle.
- Handle GET_MODE / SET_MODE 3 and re-enumeration before retrieving fresh config
  descriptors. This component does not assume descriptor index 4 is value 5.
- Run at PASSIVE_LEVEL and serialize with removal and all other USB requests.
  Quiesce transfers and invalidate previous configuration/pipe state first.
  Keep published handles only while the device/configuration remains alive.
- Use raw USBD pipe handles for bulk URBs. Do not mix config-1 WDFUSBPIPE objects
  with this selection. Freeing the selection URB does not close bus pipe handles.
- A failed call can occur after the bus changes configuration. Treat that device
  as unavailable until controlled recovery; this library does not roll back.
- For use beyond this diagnostic driver, provide bulk transfer cancellation,
  mode restoration and USB/link recovery. No automatic boot-policy changes.

Build and offline fixture tests:

For the complete later hardware sequence, use the
[native iPad test runbook](../../docs/usb-runbook.md).
`scripts/native-ipad-preflight.ps1 -RunOfflineTests` records prerequisites without
UAC. Rebuild packages use manifest v2 with source hashes; binding/control reject
stale inputs. The control runner requires successful deconfiguration before PASS.

```powershell
./scripts/test-usb-config-plan.ps1
./scripts/build-usb-component.ps1
```

The configuration-plan test builds and runs independently with the discovered
Visual Studio/MSBuild, x64 C++ toolset, Windows SDK, and ignored local mode-3 /
initial descriptor captures. The kernel component and signed package also
require WDK 10.0 kernel and application platform toolsets registered for that
Visual Studio installation; the build script reports this prerequisite before
compiling if either toolset is absent. The descriptor fixtures exercise the
same parser compiled into the kernel library.
They do **not** execute kernel URBs or prove live configuration selection, NCM,
native enrollment or Sidecar acceptance. Actual hardware testing remains open.
