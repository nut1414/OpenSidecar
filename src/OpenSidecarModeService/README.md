# OpenSidecar mode-owner service scaffold

This standalone SCM executable is a source-only lifecycle scaffold. It is
included in `OpenSidecar.sln` for compilation, but has no installer or
`CreateService` path and was not registered or run. Its entry point accepts
only SCM dispatch. At startup it verifies that the process token is
unimpersonated LocalSystem and includes the service SID for
`OpenSidecarModeOwner`, then registers the mode owner's PnP notification
observer. A future installer must configure
`SERVICE_SID_TYPE_UNRESTRICTED`; without it the service fails closed. Stop and
shutdown signals unregister the observer and stop the service. Microsoft
documents that unrestricted service SIDs are added to the service process
token ([SERVICE_SID_INFO](https://learn.microsoft.com/en-us/windows/desktop/api/winsvc/ns-winsvc-service_sid_info)).

The matching console client source is in `../OpenSidecarModeClient`. The
service creates a protected local pipe while running. It accepts one fixed-size,
versioned request per connection; rejects remote clients; and checks for an
elevated administrator token before parsing. The status request returns only
SCM state, the current service error, and whether PnP notifications started.

Five operator-gated operations are defined. `--recovery-status` reads the
previous journal and returns only its state, sequence, categorized outer/inner
result, transfer-invoked facts, and recorded topology flags/counts. It omits
the opaque GET_MODE/SET reply bytes, attachment token, and device/peer
identifiers. The client automatically displays this view before asking to arm
or rearm. The read-only baseline request
requires the exact `ARM MODE3` phrase and returns sanitized PnP/descriptor
counts and flags; it does not return device identifiers, descriptor bytes, or
opaque GET_MODE bytes. `--arm-mode3` captures a fresh baseline and writes an
armed journal record after the exact `ARM MODE3` confirmation. If a journal
already exists, only `REARM MODE3` can proceed, and the coordinator requires a
fresh config-1 GET_MODE reply equal byte-for-byte to the previous opaque reply.
For a prior `MayHaveBeenSent` or `ReplyRecorded` transaction, it also requires
a durable post-observation receipt whose sequence equals the previous journal
sequence. `PreviousGetModeBaselineMatched` reports only the GET_MODE byte
comparison and is distinct from the receipt.
`--commit-mode3` requires a separate exact `COMMIT MODE3` confirmation. The
observer-owned executor brackets current topology, durably records
`MayHaveBeenSent`, invokes the filter's SET_MODE3 IOCTL at most once, and
records sanitized outer/inner/transfer outcomes plus a bounded SET_MODE3 reply
category (`unknown`, `zero`, or `nonzero`). The byte category appears only for
a valid successful one-byte transfer; the response byte itself is not printed.
In the exact-build Mac `usbmuxd` path, zero takes the re-enumeration wait branch,
while nonzero may proceed to its preferred-configuration call when current and
preferred values differ. The Windows status does not select a configuration
from the MI_00 filter; whole-device configuration remains owned by `usbccgp`.
A missing or ambiguous result is not retried automatically. These source paths
have not been run.

`--observe-post-mode3 <journal-sequence>` is a separate read-only operation.
It accepts only the exact current sequence in `MayHaveBeenSent` or
`ReplyRecorded`, takes a fresh same-target bracket of bounded standard
descriptors and PnP inventory, then rechecks that the journal sequence/state
did not change during capture. It also runs the production descriptor/CDC
Union-to-PDO discovery routine. The response distinguishes MI_04/MI_05
parent-shape counts from the production discovery result: it reports whether
candidate inventory is complete, whether discovery succeeded, the number of
joined functions, and whether exactly one was discovered. These are discovery
results only; they do not establish NCM negotiation or session readiness. The operator can compare all fields
with the armed config-1 baseline; the service does not interpret mode bytes or
claim that a mode transition occurred. It sends no GET_MODE/SET_MODE3 or other
vendor/class request, does not select configurations, does not change binding,
and never claims that the mode transition succeeded or that physical
continuity across re-enumeration is proven. A notification generation change
or disagreement between descriptor and PnP active-configuration values makes
the client report the snapshot as incomplete; the operator may request a new
observation after enumeration settles. Cancellation is checked between PnP
and interface-list items; an individual synchronous SetupAPI/Configuration
Manager or hub-descriptor call must return before its cancellation check can
run. This source addition has not been runtime validated.

After the stable bracket completes, the service rechecks the journal sequence
and state, then flushes a sequence-bound observation receipt before returning
success. If any completeness/bracketing condition or the flush fails, it
returns an error and does not report a persisted receipt. The receipt indicates
only that a complete bounded host-local snapshot was observed for that journal
sequence; it does not establish a successful mode change or physical identity
across re-enumeration. A prior `Armed` record does not require this receipt
because it has not crossed the durable send boundary.

Overlapped connect/read/write operations are cancelled by the service stop
event. Malformed or oversized messages are disconnected, and an uncertain
disconnect or failed `RevertToSelf` stops the service. GET_MODE and SET_MODE3
run only after pipe-client validation, on the unimpersonated LocalSystem service
worker; the observer serializes topology captures and the transition. Stop
signals are checked between inventory operations, and `ServiceMain` calls
`CancelSynchronousIo` on the pipe worker before joining it so a pending hub or
filter IOCTL can be cancelled. Individual SetupAPI/Configuration Manager
calls remain synchronous; cancellation is observed after each returns. The
service retries cancellation every 50 ms, refreshes STOP_PENDING every 3
seconds, and fail-stops its own process after 30 seconds if the pipe worker
still has not exited; a failed wait on the worker handle also fail-stops the
service process. This abrupt path has not been runtime-validated.

The service project and operator client are built by the solution but remain
outside its staged install package and install flow. The filter endpoint
position and request routing are not verified on this PC. Do not register, run,
or use these components for a USB transition until a current exact package,
signer, rollback workflow, machine security state, and authorization are
reviewed. The ordinary SessionHost remains a per-user executable and must not
host the machine journal or filter IOCTL client.

The fixed operator-pipe protocol is version 9 and adds a distinct, bounded
inbox-UsbNcm service-devnode inventory to the post-mode observation. It keeps
UsbNcm counts separate from registered WinUSB paths and does not gate the
existing journal receipt. Older protocol versions are rejected by the service;
deploy a matching service/client pair.

Version 9 also carries bounded, sanitized registry/PnP observations in the
baseline and post-mode summaries: configuration values from the SetupAPI
`DIREG_DEV` hardware key and its separately queried nested `Device Parameters`
subkey, LowerFilters counts, and EnumeratorClass state/type/approved status.
These are separate observations;
the service does not label either configuration-value location as the
effective USBCCGP policy or use them to select a configuration. They are not
persisted in the mode journal.

An isolated Release build can be produced with:

```powershell
& 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\MSBuild\Current\Bin\MSBuild.exe' `
  .\src\OpenSidecarModeService\OpenSidecarModeService.vcxproj `
  /p:Configuration=Release /p:Platform=x64 /v:minimal
```

The configured output is under `.task-tmp/mode-service/`; use a unique
`OutDir`/`IntDir` for any future source validation to preserve existing user
artifacts. Building is not runtime validation and does not authorize install.

For a matching, reviewable service/client pair without touching the install
package, use `scripts/build-mode-owner-candidate.ps1`. It builds both projects
into a unique `.task-tmp/mode-owner-review/candidate-*/` directory and stages
only their EXEs plus a source/binary hash manifest, an undeployed warning, and
a `BUILD_COMPLETE.txt` marker written last. Partial output is marked incomplete.
The candidate builder does not sign or register the service or run either
binary; signature status is recorded so an unsigned result cannot be mistaken
for a deployment-ready package.

### REARM observation receipt — 2026-11-02

Before the receipt change, REARM did not require a successful `--observe-post-mode3`; the old `ReconcilesPreviousAttempt` bit represented only the GET_MODE byte comparison. Current source uses `PreviousGetModeBaselineMatched` for that check and stores the observation receipt separately. REARM from `MayHaveBeenSent` or `ReplyRecorded` now requires the complete stable post-observation receipt for that exact sequence, plus the existing fresh config-1 baseline, matching opaque GET_MODE bytes, and explicit operator confirmation.

The receipt proves only that the bounded observation completed for that journal sequence. It does not prove mode-transition success, NCM readiness, admission, or same-device continuity across re-enumeration. `TransactionV1` and unknown journal schemas fail closed; no automatic migration or receipt synthesis occurs. Recovery, idempotent receipt confirmation, and rearm now require a successful journal flush before exposing or consuming an existing receipt, because a failed earlier flush can leave cached registry bytes visible. After this flush-recovery hardening, the affected ModeService and ModeClient Release x64 projects were built on 2026-11-02 into the isolated `.task-tmp/mode-receipt-flush-hardening-20261102` tree (exit 0); the ModeOwner static library was built as the service project reference. No tests or runtime validation were performed, and no USB action is authorized by this documentation.
