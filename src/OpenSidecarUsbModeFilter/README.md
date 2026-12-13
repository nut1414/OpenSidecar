# OpenSidecar MI_00 mode-request filter prototype

## Current status — 2026-11-03, after verified restore

**Latest diagnostic result:** a separately signed traced attempt identified
`WdfUsbTargetDeviceCreateWithParameters` returning `0xC00000BB`
(`STATUS_NOT_SUPPORTED`) in PrepareHardware, after successful DeviceAdd and
control-device creation. Automatic exact-package restoration verified the
original baseline. No Mode3/service action occurred. See
`research/windows-mode-filter-start-failure-20261103.md`. This supersedes the
unknown-stage statements in the older history below; the internal WDF/lower
stack cause remains unproven.

The first signed filter staging experiment produced MI_00 problem code 10.
The package was removed and the saved PnP/filter baseline verified restored.
No Mode3 request or service deployment occurred. Test-signing/Code Integrity
restoration is separate and remains unfinished. The failing WDF operation and
status are unknown; this does not show that the iPad rejected Mode3.

Package/service transaction workflows now exist. The source-only readiness
statements in the historical architecture notes below are superseded by
`scripts/mode3-filter-package-transaction.README.md` and the latest entries in
`research/windows-port-continuation-20261028.md`.

An unsigned diagnostic candidate was built in
`.task-tmp/mode-transition-candidate-startup-diagnostics-20261103-review`.
Its manifest hashes source inputs and artifacts. Compilation, linking and
catalog generation passed with WDK package verification enabled. It was not
signed, installed or run. Existing deployment pins do not cover this candidate.

The ETW provider `OpenSidecarUsbModeFilter`, GUID
`4b2aa538-b954-44b1-86fc-67bbb56af413`, emits `DriverStartStage` with numeric
`Stage` and unsigned 32-bit NTSTATUS `Status` only. IDs 1–15 are preserved:

| New stage | Meaning |
| --- | --- |
| 16 | PrepareHardware entered |
| 17 | Removed/already-attempted state rejected |
| 18 | USB target creation returned |
| 19 | Device descriptor validation failed |
| 20 | PrepareHardware completed successfully |
| 21 | D0Entry entered |
| 22 | D0Entry suppressed readiness after removal/attempt |
| 23 | D0Entry completed with readiness status |

Entry-event success means only that the callback began. Stage 22 does not mean
ready; stage 18 is omitted when a USB target is reused. Enable this provider
before attachment. Missing events alone cannot prove which step failed or
that tracing was enabled. No mode requests were added by this instrumentation.

## Historical prototype architecture

This is a source-only KMDF filter prototype for investigating the one-shot
Apple mode request on the iPad's MI_00/WPD function stack. A candidate
Extension INF now targets the observed MI_00 hardware ID and declares an upper
filter. Before creating its framework device object, the driver also checks
the PnP hardware-ID property for the exact `USB\VID_05AC&PID_12AB&MI_00`
interface family; malformed, oversized, or nonmatching property data fails
closed. PrepareHardware later checks the USB device descriptor VID/PID. These
are independent guards. It is not yet a validated or installable package. It
is separate from `OpenSidecarUsbDriver`, whose whole-device diagnostic INF
replaces Apple parent policy.

The driver project includes the candidate INF so a WDK build can run Inf2Cat
and generate an unsigned catalog. Project signing defaults to `Off`; the build
does not select or create a signer. This makes the INF/catalog inputs
reproducible, but does not validate filter attachment/order or USB request
routing at runtime and does not make the package installable/trusted. There is
no installer or authorized package/signing workflow. Do not sign, stage, or
install this prototype until the exact filter position and WPD interaction are
reviewed, USB-target/configuration behavior and re-enumeration lifetime are
resolved, and the package signer and rollback workflow are reviewed and
separately authorized.

This project remains standalone: it is not included in `OpenSidecar.sln` or
the existing install/package scripts. Building the project directly produces
an unsigned catalogued package only when the WDK packaging checks are
available or explicitly handled; it does not install or trust the package.

The driver performs no vendor/mode request in DriverEntry, DeviceAdd, or
PrepareHardware. PrepareHardware creates a WDF USB target and checks the
device descriptor VID/PID. WDF USB-target creation may retrieve standard device
and first-configuration descriptors, so attachment is not bus-idle and may
cause standard descriptor control transfers before the VID/PID check. It does
not call SelectConfig, select configuration 5, deconfigure the composite
device, or choose interface pipes. The filter checks the NTSTATUS from
WdfUsbTargetDeviceCreateWithParameters; the subsequent
WdfUsbTargetDeviceGetDeviceDescriptor API returns VOID and has no status to
propagate ([Microsoft DDI](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfusb/nf-wdfusb-wdfusbtargetdevicegetdevicedescriptor)). User-mode operations would be explicitly
issued through a separate global KMDF control device opened through its DOS
symbolic link. This avoids depending on WPD forwarding custom IOCTLs sent
through the MI_00 device stack. The control device permits only the
`OpenSidecarModeOwner` service SID and refuses operations unless exactly one
filter instance exists and exactly one is ready. Elevated operators must use the
service's authenticated local pipe; direct administrator access to the filter
could bypass the durable transaction journal. The filter itself only checks
VID/PID; the absent future INF must enforce MI_00 targeting. The control device
is created with the first filter instance and deleted after cleanup of the last
one drains its active operations. A dedicated lifecycle lock serializes deletion
with a concurrently arriving filter instance, so fast mode-switch re-enumeration
cannot collide with the old global DOS link:

The MI_00 filter itself does not create an I/O queue, so KMDF forwards ordinary
WPD requests to the next lower driver. Its separate control device owns the
prototype IOCTL queue.

The control path tracks each in-flight operation. D0 exit, hardware release,
and device cleanup first prevent new operations and then wait for active
synchronous transfers to finish before continuing teardown. Surprise removal
marks the target unavailable and returns so WDF removal can proceed; later D0
exit/release callbacks drain active transfers. This does not transfer
power-policy ownership to the filter, and mode-switch detach/cancellation
ordering on the target stack remains unverified.

`ReleaseHardware` also deletes the WDF USB target after the operation drain and
clears the context pointer. A later `PrepareHardware` therefore creates a
target for the newly prepared hardware lifetime instead of reusing the prior
target object.

- `IOCTL_OPENSIDECAR_MODE_FILTER_GET_MODE` sends the measured vendor/device IN
  request `0x45`, value 0, index 0, length 4.
- `IOCTL_OPENSIDECAR_MODE_FILTER_SET_MODE3` includes the caller's previous
  four-byte GET_MODE response and the ephemeral 16-byte attachment token
  returned by GET_MODE. The token is generated with the system RNG for each
  filter `DeviceContext`; it is not persisted, logged, or printed. The filter
  compares it with the selected ready context before sending any USB request,
  then performs a fresh GET_MODE and requires an exact byte match before
  consuming a one-shot opportunity and sending vendor/device IN request
  `0x52`, value 0, index 3, length 1. A replacement filter instance with the
  same GET_MODE bytes therefore fails the token check before a USB request.
  A timeout, removal, or failed/ambiguous result cannot be retried on that
  instance. The driver does not interpret the opaque GET_MODE bytes; the caller
  must establish from observed evidence that the current mode is the intended
  pre-transition mode before issuing SET_MODE3.

The v3 control-transfer ABI returns operation, NTSTATUS, bounded transfer
lengths, mode-command response bytes, the attachment token, and a fixed flag
indicating whether the SET_MODE3 transfer routine was invoked. The flag is set
immediately before calling the WDF USB transfer API: clear proves the driver
rejected the request before that call; set means the transfer outcome may be
ambiguous, not that the iPad accepted the mode change. The outer IOCTL
completion status remains separate from `OperationStatus`. The token is kept
only in service memory and is not written to the machine journal. The reply
contains no device path, serial, descriptor, pairing data, or session identity.
The caller must durably commit its attempt before SET and must treat an invoked
transfer as potentially causing immediate removal/re-enumeration even if the
synchronous transfer reports an error.

### Vendor control setup-packet source check — 2026-11-02

The control setup fields match the existing whole-device diagnostic source:
GET_MODE uses vendor/device IN request `0x45`, value 0, index 0, length 4;
SET_MODE3 uses vendor/device IN request `0x52`, value 0, index 3, length 1.
`DiagnosticDriver.cpp` uses `URB_FUNCTION_VENDOR_DEVICE` and
`USBD_TRANSFER_DIRECTION_IN` for both. The candidate calls
`WDF_USB_CONTROL_SETUP_PACKET_INIT_VENDOR` with `BmRequestDeviceToHost` and
`BmRequestToDevice`; Microsoft's DDI defines those parameters as direction then
recipient, and `BmRequestToDevice` has value 0 meaning device recipient. This
confirms the setup-packet shape and measured request fields only. It does not
prove that the WDFUSBDEVICE target sends these transfers successfully from the
upper MI_00 Filter DO through the live WPD/WinUsb stack.

References: Microsoft's
[vendor setup-packet initializer](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfusb/nf-wdfusb-wdf_usb_control_setup_packet_init_vendor)
and [USB control recipient enum](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfusb/ne-wdfusb-_wdf_usb_bmrequest_recipient).

## Unproven contract

The local WDK and Microsoft documentation establish the API shape, not successful
`WDFUSBDEVICE` creation or request routing from a filter beneath this specific
WPD/USBCCGP/AppleLowerFilter stack. Microsoft documents endpoint zero as a
device-level endpoint available before configuration selection, and its WDF
control-transfer API does not document `SelectConfig` as a prerequisite for
such a request. The source therefore omits function configuration selection to
avoid an unnecessary operation against WPD/USBCCGP. This is still not proof the
API works on the exact filter stack. The prototype has only passed a local
compile-only check; it has not been linked, packaged, installed, or run on
hardware. Runtime proof, exact MI_00 AddFilter position, and the separately
reviewed package/rollback remain required.

## Microsoft stack/API documentation review — 2026-11-01

Microsoft's device-specific filter documentation confirms that Windows 10 1903+ INF `AddFilter` can register a filter as upper or lower. The `AddFilter` documentation also states that if the base driver package does not define filter levels, a position-only filter is inserted into the upper/lower list in effectively arbitrary order. Therefore, selecting `FilterPosition=Lower` does not by itself establish the needed relative position against this device's WPD, USBCCGP, and AppleLowerFilter components; the actual stack must be inspected and validated before declaring an installable INF.

Microsoft's WDF documentation describes `WdfUsbTargetDeviceSendControlTransferSynchronously` as sending a USB control request through a `WDFUSBDEVICE` I/O target, and the control-transfer overview describes those methods as targeting the default endpoint. The general WDF USB overview separately says `WdfUsbTargetDeviceSelectConfig` is required to select a configuration before the framework creates the selected configuration's interface/pipe objects. The mode-filter prototype uses a device-target control transfer and does not create/select interface pipes, so the docs support the API shape but do not establish routing/success for this filter's exact MI_00 stack or lifecycle. Hardware-stack/runtime validation remains required.

The same Microsoft USB guide describes `WdfUsbTargetDeviceCreateWithParameters` as creating a USB target associated with the USB device FDO, and the DDI states that creating the USB target opens the USB device for I/O. The candidate calls it from `PrepareHardware` on a WDF **Filter DO** above WUDFWpdMtp. The DDI accepts a generic `WDFDEVICE` parameter and does not explicitly rule out a Filter DO, but neither the guide nor the DDI guarantees that this upper filter can open/use the target while the WPD/WinUsb stack owns the device. Framework descriptor reads and current-function coexistence therefore remain explicit side-effect and runtime gates.

Primary Microsoft references:
- https://learn.microsoft.com/en-us/windows-hardware/drivers/install/installing-a-filter-driver
- https://learn.microsoft.com/en-us/windows-hardware/drivers/develop/device-filter-driver-ordering
- https://learn.microsoft.com/en-us/windows-hardware/drivers/install/inf-addreg-directive
- https://learn.microsoft.com/en-us/windows-hardware/drivers/install/inf-addfilter-directive
- https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/working-with-usb-devices
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfusb/nf-wdfusb-wdfusbtargetdevicesendcontroltransfersynchronously

### KMDF USB filter vendor-command precedent — 2026-11-02

Microsoft's USB firmware-update guidance describes a USB device filter that
sends vendor-specific commands from KMDF and is installed as a **lower** filter.
This confirms that a KMDF USB filter can be part of a vendor-command design in
general. It does not validate this prototype's **upper** MI_00 placement, its
`WdfUsbTargetDeviceCreateWithParameters` call on this Filter DO, or request
routing through the live WPD/WinUSB stack. The current `FilterPosition=Upper`
candidate therefore remains a source hypothesis; changing it to lower would
also require a fresh review of coexistence and ordering with WinUsb and Apple
filters. See Microsoft's
[USB device firmware-update filter guidance](https://learn.microsoft.com/en-us/windows-hardware/drivers/stream/device-firmware-update-for-usb-devices-without-a-co-installer).

No package, INF, or driver code changed from this review. No build, test,
installation, signing, trust, or device operation was performed.

This was read-only documentation review; no INF/package or source behavior was changed, no tests/builds ran, and no hardware/machine state changed.

## Live Windows MI_00 filter stack observation — 2026-11-01

Read-only PnP properties on the current Apple composite device show the whole-device devnode bound to `usbccgp` via `oem0.inf` with `AppleLowerFilter` in its lower-filter property. Its only present direct child is MI_00, bound to `WUDFWpdMtp` via `wpdmtp.inf` with `WinUsb` in its lower-filter property. The device remains status OK. I kept all device instance IDs, hardware-ID values, ContainerIds, and parent paths in memory and did not print them.

The host INF files were read only for filter directives. `oem0.inf` SHA-256 is `71EF7DBEF3E7B2C1BDC32C1A4400AA5F92C5C7EEE9EF6261385C54CD9D0E26A6`; `wpdmtp.inf` SHA-256 is `D66448B2702B787B31E7A36BF54B4B93B06CCBE33BA4BB07D4B307A29D2C41CA`. `oem0.inf` declares the Apple lower filter. `wpdmtp.inf` appends legacy `WinUsb` to `LowerFilters`. Neither INF contains `AddFilter`, `FilterLevels`, or `FilterDefaultLevel` metadata. This confirms that a candidate MI_00 filter must coexist with an actual WPD `WinUsb` lower filter; Microsoft's general `FilterPosition=Lower` semantics do not prove relative ordering here. The parent `AppleLowerFilter` is a separate stack from the MI_00 function stack. This live stack observation does not prove that the mode filter's WDF USB target/request routing works.

Updated the prototype README with the live stack fact and revised package-position gate. No INF, binary, certificate, device binding, or filter list was changed. No test/build, UAC, mode request, restart, or rollback occurred.

## Current package/build wiring review — 2026-11-01

The live `oem0.inf` and `wpdmtp.inf` files have valid Authenticode signature status on this PC (signer identities were not emitted). Static search confirms `OpenSidecarUsbModeFilter.vcxproj` is not referenced by the current solution, `scripts/build.ps1`, or `scripts/install.ps1`; it remains an isolated source prototype, not a product driver component.

Microsoft's filter-ordering documentation adds an important nuance: legacy `AddReg` with `FLG_ADDREG_APPEND` adds a service to a multi-string filter list, but extension-INF append order is not guaranteed when multiple extensions participate. Position-only declarative `AddFilter` without base-defined levels does not provide a named relative level; the actual compound filter list must be inspected after registration. The current host's `wpdmtp.inf` appends `WinUsb` to MI_00 `LowerFilters`, while the separate parent INF installs `AppleLowerFilter`. Any future package must preserve both stacks and validate the resulting MI_00 `DEVPKEY_Device_CompoundLowerFilters` and device stack before sending GET_MODE/SET_MODE3.

Sources: Microsoft Learn pages `device-filter-driver-ordering`, `inf-addfilter-directive`, and `inf-addreg-directive` (links are in this README's source review section). This was static/read-only review; no tests/builds, package creation, install, signature trust, UAC, mode request, or device/system changes occurred.

## MI_00 upper-filter placement candidate — 2026-11-01

A follow-up read-only review queried the MI_00 devnode's compound filter properties: `CompoundUpperFilters` is empty, and `CompoundLowerFilters` contains only `WinUsb`; service is `WUDFWpdMtp`. The whole-device parent carries `AppleLowerFilter` on its separate usbccgp stack. Consequently, if a future device-specific extension INF is reviewed, `AddFilter` with `FilterPosition=Upper` on the exact MI_00 hardware ID is a concrete candidate: on the observed stack it would be the only upper filter, above WUDFWpdMtp and the existing WinUsb lower filter, without changing the Apple parent or WPD base package. This is a static placement candidate only; re-read `DEVPKEY_Device_CompoundUpperFilters` and inspect the actual stack after any authorized registration. Any competing upper filters would still require stack-order review.

The apparent MI_00 `WinUsb` lower-filter property does not expose a reviewed user-mode GET_MODE path. The existing WinUSB probe is bound to a particular interface GUID and hard-requires MI_01. The installed WPD INF's WinUsb service association is part of the WPD stack, and no separate MI_00 WinUSB interface path has been established. `WinUsb_Initialize` in the existing probe is explicitly non-passive and can query descriptors/reset pipe policy. Do not retarget or run it on MI_00 without a separately reviewed workflow.

This candidate does not establish that the prototype can create a WDF USB target or route endpoint-zero requests from an upper filter on the actual MI_00/WPD stack. It also does not solve the per-instance one-shot resetting after re-enumeration: no stable identifier/attempt-latch policy has been demonstrated across mode transition. No INF/package was created; no request/install/trust/device operation was performed.

## Source-only Extension INF candidate — 2026-11-01 20:49 +01:00

`OpenSidecarUsbModeFilter.inf` is a source-only Extension INF candidate added after the read-only window27 MI_00 interface inventory. It targets `USB\VID_05AC&PID_12AB&MI_00` and registers `OpenSidecarModeRequest` as an upper device filter, preserving the existing `WUDFWpdMtp` function driver and legacy `WinUsb` lower-filter association. The current inventory found no known WinUSB class interface on MI_00; the only named class match was public WPD. The candidate does not modify the parent `usbccgp` stack or AppleLowerFilter.

The selected `FilterPosition=Upper` follows the live stack observation (no compound upper filters; WinUsb only in compound lower filters) and is the only useful candidate for the current topology, but runtime order/attachment is not verified. Microsoft documents position-only AddFilter without base-defined filter levels as effectively arbitrary within upper/lower lists; inspect the resulting compound stack after any separately authorized registration. Microsoft also requires AddFilter under a matching DDInstall.Filters section and supports extension INFs defining device filter services. References: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/inf-addfilter-directive and https://learn.microsoft.com/en-us/windows-hardware/drivers/install/using-an-extension-inf-file.

The ExtensionId `{D98AEA42-220F-4CDE-9B83-DE7BE9EAE8C6}` is reserved for this candidate and must remain stable for any revision of the same extension package. No catalog was generated; there is no package signer, source-matched binary, installer, guarded restore workflow, or current signing authorization. The INF has not been run through InfVerif/Inf2Cat and is not installable as delivered. It also does not resolve the filter prototype's global single-ready-device control endpoint, per-instance one-shot resetting on re-enumeration, stable attachment identity, or WDF endpoint-zero behavior on the WPD stack. Do not build/stage/install/trust this candidate or send GET_MODE/SET_MODE3 until those source/package and current authorization gates are closed.

No device/system state changed when adding the source candidate. The candidate is design progress only, not a product mode-transition owner or a successful transition.


## Extension INF static-review corrections — 2026-11-01 20:50 +01:00

A read-only review found two concrete candidate defects. The project file does not override its output name, so the INF's `ServiceBinary`, CopyFiles, and SourceDisksFiles references now use `OpenSidecarUsbModeFilter.sys`, matching the project name. The INF's decorated model minimum was raised from Windows 10 build18362 to Windows11 build22000 because the project explicitly selects KMDF1.33 and Microsoft's KMDF version history places 1.33 support on Windows11 21H2/Server2022 or later. The current PC reports Windows11 Pro build26300, which is within the candidate's declared OS floor. Sources: https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/kmdf-version-history and https://learn.microsoft.com/en-us/windows-hardware/drivers/install/inf-addfilter-directive.

This is static correction only. No InfVerif/Inf2Cat, build, package signing, or install was run; the INF remains an unsigned, unvalidated candidate without rollback workflow or current authorization.


## Source-only candidate validation — 2026-11-01 20:53 +01:00

`InfVerif.exe /w /v src/OpenSidecarUsbModeFilter/OpenSidecarUsbModeFilter.inf` passed (`INF is VALID`). The x64 Release KMDF driver compiled successfully with `/p:SignMode=Off` into the isolated candidate directory. The first build attempt invoked the signing task and failed because no file digest algorithm was configured; it did not sign or trust anything. Re-running with SignMode=Off succeeded. The `.sys` was staged with the INF in `.task-tmp/mode-filter-package-candidate-20261101-2052/package/`; `Inf2Cat.exe /driver:<that-directory> /os:10_25H2_X64 /verbose` completed its signability check with no errors or warnings and generated an unsigned catalog.

Staged candidate hashes: INF `7986D833AF0D3BA15C50AB22B72E4071027396BEF71B76C80710E65C763EE545`; SYS `A5BF7E3180F4E330C43F757EA08191234E5DF180E3E39635A79565BAFA75CF77`; CAT `2B0C4EFB318B49E17ABDB7F361E23D59EE609C24CC2E898465E877E30978E6FB`. This proves local INF/signability checks and source compilation for this unsigned candidate only. It does not establish runtime behavior, signature trust, package provenance in Driver Store, or safe installation. No certificate was created/imported, no package was signed/staged/installed, no boot or Code Integrity policy changed, and no device was restarted.

## Privileged one-shot transition owner design gate — 2026-11-01

Source review confirms there is no SessionHost/DeviceHost caller for this prototype; the source-only service is now solution-built but not installed. The global KMDF control endpoint is restricted by SDDL to LocalSystem, with elevated operators routed through the service's authenticated pipe. Its filter-level `ModeRequestAttempted` flag belongs to `DeviceContext`; `DeviceAdd` initializes a fresh flag after re-enumeration. A `DriverContext`-only latch would span generations only while the same driver object remains loaded, which is not established for the removal path and would also need a deliberate re-arm policy for later connections. Do not treat that as durable transaction state.

The WPD public interface's successful zero-access `CreateFile` observation is not a supported vendor-control path. The ordinary SessionHost must not send mode requests through it. The smallest defensible product boundary is a LocalSystem service as the sole caller of the existing global IOCTL, plus an explicitly elevated operator control client. Preserve the filter ACL and its per-instance one-shot as defense in depth.

The service transaction should be machine-wide and fail closed, without persisting a USB instance ID, ContainerId, serial, or peer identity whose cross-mode stability is unproved:

1. An explicit operator arm follows a fresh pre-transition topology/mode observation and requires one candidate MI_00 target. The service persists an armed operation record.
2. Before issuing SET_MODE3, durably commit `may_have_been_sent` and flush the journal. If service/process state is recovered in that phase, never retry automatically.
3. The service records the reply's `SETMODE3_TRANSFER_INVOKED` flag separately from outer IOCTL and inner operation statuses. If set, completion is potentially ambiguous. A clear flag proves only that this driver invocation failed before calling its transfer API. A successful one-byte transfer moves only to `awaiting_fresh_topology`; it does not establish mode5, NCM, or session readiness.
4. A later sanitized descriptor/PnP observation may record that the desired config/Union/PDO topology is present. Keep this observation separate from physical-device continuity and from Companion/Rapport/Sidecar admission. Re-arm requires a new explicit operator action and validated pre-transition state; disconnect, timeout, process restart, or a new PnP generation alone never clears the prior operation.

Implementation still needs a reviewed durable-store ACL/atomic-write design, service/client IPC and operator UX, crash/recovery semantics, a current driver package/signer/restore workflow, and runtime validation of the actual filter stack/request route. The present source prototype is not yet an integrated transition feature; no source behavior, package wiring, or machine state changed in this design review.

### Persistence and IPC boundary audit — 2026-11-01

The existing persistence helpers are not reusable as-is for this journal. The
Companion credential writer uses current-user DPAPI and inherits its parent
directory ACL; its write-new secret-record format has no state-transition or
recovery protocol. The driver log is append/free-form diagnostic output with
broader service/user access and no per-transaction durable flush. Neither is an
authorization journal.

The future LocalSystem service should be the only journal writer and filter
IOCTL caller. A fixed-field, versioned machine-wide record must exclude device,
container, serial, peer, and key identifiers; reject corruption or unexpected
ACLs; and durably commit `may_have_been_sent` before the IOCTL. Any recovered
uncertain send is operator-review-only and never retried automatically. A
versioned local operator pipe should reject remote clients and validate the
client token before ARM/REARM. HKLM is only a storage candidate: its exact DACL,
flush durability, serialization, and crash-recovery behavior require separate
review before claiming the journal safe. No service, journal, pipe, USB request,
or package action is implemented by this audit.

### Transaction-owner source integration correction — 2026-11-02

The 2026-11-01 persistence/IPC audit above predates the current source tree.
`OpenSidecarModeOwner`, `OpenSidecarModeService`, and
`OpenSidecarModeClient` now provide source for an authenticated operator pipe,
durable `MayHaveBeenSent` journal transition, one-shot SET_MODE3 execution,
sanitized reply recording, and explicit operator-only recovery/rearm. The
service calls `ModeTopologyObserver::ExecuteMode3Once`; after service recovery,
a nonempty journal is review-only and cannot recreate the in-memory send
permit. This is the intended cross-reenumeration retry guard for the service
path.

The filter's `ModeRequestAttempted` bit remains per `DeviceContext` and is
reset for a fresh filter instance. It is a per-instance duplicate guard, not a
durable transaction latch. The service/client are source-only, unregistered,
and unrun; the filter package, signer, restore workflow, stack placement, and
USB request routing remain unvalidated. Do not infer a working transition or
attempt it without the exact current package and separate authorization.

#### Service-specific control-device ACL — 2026-11-02 08:38 +01:00

Changed the control-device DACL from the broad LocalSystem SID to the fixed
service SID for `OpenSidecarModeOwner`. Windows `sc.exe showsid` returned
`S-1-5-80-1856924102-1647572494-2492990846-2238348702-2486450135` even though
the service is not installed; the command was read-only. The service now
checks at startup that its process token is LocalSystem, unimpersonated, and
contains this service SID as an enabled or enabled-by-default group. Future
service registration must configure `SERVICE_SID_TYPE_UNRESTRICTED`; without
that, service startup fails and the filter device remains inaccessible. This
uses the service SID behavior documented by [Microsoft](https://learn.microsoft.com/en-us/windows/desktop/api/winsvc/ns-winsvc-service_sid_info).
Neither the service nor filter is installed or run, so runtime ACL behavior
remains unverified.

#### Attachment-token lifetime source correction — 2026-11-02

Source review found that `RemoveFromReadyList` zeroed `AttachmentToken` on every D0 exit and hardware-resource release, while the same WDF device object could later re-enter D0 without generating a new token. The filter would then be advertised Ready with an all-zero token; the mode-owner journal correctly rejects it. The source now preserves the per-WDF-device random token across D0/PrepareHardware/ReleaseHardware cycles and wipes it only in the permanent `DeviceCleanup` after active operations drain. The one-shot mode-request latch is unchanged and remains consumed for that WDF-device instance.

This is a source-only lifecycle correction. It has not been WDK-built or runtime-validated; the available unsigned package predates both this source change and the current INF. No install or mode request is authorized by this change.

#### Kernel-side MI_00 hardware-ID gate — 2026-11-02

An independent source review found that the Extension INF selected MI_00 but the driver itself checked only USB VID/PID. `DeviceAdd` now queries the `DevicePropertyHardwareID` property before `WdfDeviceCreate`, accepts only a well-formed bounded multi-string containing the exact MI_00 interface-ID prefix, and rejects query errors, malformed data, other interface numbers, or other vendor/product IDs. This query reads PnP property data and sends no USB request. Microsoft documents `WdfFdoInitQueryProperty` as a pre-device-create property query ([API](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdffdo/nf-wdffdo-wdffdoinitqueryproperty)); the exact filter-stack property behavior remains runtime-unverified.

This is source-only defense in depth; the change itself was not built at the time it was made. The earlier unsigned package predates this `.cpp` change and must not be used; see the later current review candidate below. No candidate is signed or install-authorized.

#### Current unsigned review candidate — 2026-11-02 08:57 +01:00

After the source corrections above, the user authorized an isolated Release x64 build using `scripts/build-mode-transition-candidate.ps1 -Configuration Release -RunId 20261102-0857-current-src-review1`. Owner library, service, operator client, and KMDF filter compiled successfully. The WDK signability check completed with zero errors/warnings and generated a catalog. Candidate output is under `.task-tmp/mode-transition-candidate-20261102-0857-current-src-review1/`; manifest SHA-256 is `EA5E7FFE7C6DF22DD9D34AE1F0588D91D3C805464C39C1FB9B1FFFEB1C86431F`. The SYS and CAT both report Authenticode `NotSigned`. This output is only an unsigned review candidate; nothing was signed, staged, installed, trusted, registered, or run. The manifest hashes the five output artifacts but does not include a source-tree hash; preserve the exact source hash recorded in the continuation report when reviewing this build. Filter stack position, endpoint-zero routing, service registration/SID type, signer, rollback workflow, and runtime behavior remain unverified.

## Current unsigned review candidate — 2026-11-03 07:53 +01:00

Rebuilt the current ModeOwner/ModeService/ModeClient/MI_00 filter sources with:

    & .\scripts\build-mode-transition-candidate.ps1 -Configuration Release -RunId 20261103-0753-current-src-review1

The isolated Release x64 build completed for the owner library, service, operator client, and KMDF filter. WDK package verification was enabled (not skipped); Inf2Cat signability reported no errors or warnings and generated a catalog. Bundle: .task-tmp/mode-transition-candidate-20261103-0753-current-src-review1/artifacts; manifest SHA-256 57A1599C53E2708AF582A3D5CC341304BF836A5E19ED799122340FA0C9F7B37D; source input count18. Filter SYS SHA-256 0D5ABD00AD045EC0F8BD298E3EBE7585B160D9632AAF9104C50DD49948A964F5; CAT SHA-256 113215F912DDE98A9FD1D56F8ACE643BB8A8D4BD64FA49A6EFCC5AA0FEA8168F. Authenticode reports SYS and CAT NotSigned. Manifest records install_or_trust_performed=false and service_registered_or_run=false. No signing, staging, registration, install, trust, service run, device restart, or USB request occurred. This is a current unsigned source candidate only; it does not establish package trust, filter order, endpoint-zero routing, config5 enumeration, or runtime behavior.

## Composite-parent ownership and configuration-selection boundary — 2026-11-03

The MI_00 Mode3 filter and the whole-device configuration-selection diagnostic
are separate, incompatible stack designs. `OpenSidecarUsbModeFilter.inf` is an
Extension INF matched to `USB\VID_05AC&PID_12AB&MI_00`; it requires USBCCGP to
own the composite parent and create the MI_00 child stack. In contrast,
`OpenSidecarUsbDriver.inf` matches the whole-device ID
`USB\VID_05AC&PID_12AB` as a USBDevice driver. Its parent `DelReg` removes the
`LowerFilters` and `OriginalConfigurationValue` values, and the diagnostic
driver submits a whole-device select-configuration URB and owns the resulting
interface/pipe handles. Microsoft documents that a driver matched to the
composite parent takes the place of USBCCGP; function drivers should match an
interface ID ([USBCCGP overview](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/usb-common-class-generic-parent-driver),
[composite enumeration](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/enumeration-of-the-composite-parent-device)). Do not install or combine the whole-device diagnostic INF with this MI_00 extension.

With USBCCGP managing the parent, config selection is a parent-level policy.
Microsoft documents `OriginalConfigurationValue` and `AltConfigurationValue`
on the parent hardware key as the supported mechanism for selecting a
non-default composite configuration; a function child cannot select the
whole-device configuration ([USBCCGP configuration selection](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/selecting-the-configuration-for-a-multiple-interface--composite--usb-d)). The Mode3 request is a separate vendor control request and does not itself
select config5. Windows60 currently advertises only configs1–4 with config1
active, so a config5 parent policy is not justified by current Windows
evidence. First issue only a separately reviewed/authorized Mode3 request, then
observe the re-enumerated descriptor set and active configuration. Any future
parent policy requires its own exact package, signer, rollback and authorization
review. The current `build-mode-transition-candidate.ps1` uses a fixed artifact
whitelist for the MI_00 filter/service/client and does not package
`OpenSidecarUsbDriver.inf` or its binary.

## Parent-stack variant — 2026-11-03

The MI_00 attempt measured `WdfUsbTargetDeviceCreateWithParameters` returning
STATUS_NOT_SUPPORTED. Microsoft documents that UMDF drivers (here the
`WUDFWpdMtp` reflector below this filter) do not accept internal device-control
IRPs from kernel clients, and all URBs use that IRP. A separate source candidate,
`src/OpenSidecarUsbParentModeFilter`, compiles this same driver with
`OPENSIDECAR_MODE_FILTER_PARENT`. It installs as an upper filter on the exact
composite parent `USB\VID_05AC&PID_12AB`, above USBCCGP. USBCCGP,
AppleLowerFilter and the WPD/WinUsb child stack stay in place. The two variants
share a control-device name and are mutually exclusive. A parent start failure
disables every composite function. Routing through USBCCGP is not validated. See
`research/windows-parent-mode-filter-candidate-20261103.md` for build hashes and
the gates that remain before any staging.
